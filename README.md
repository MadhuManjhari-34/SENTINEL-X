# SENTINEL X — Governed Autonomous Cyber Defence

**An Evidence-Driven, Policy-Governed Cybersecurity Investigation Framework**

## Overview

SENTINEL X is a defensive cybersecurity engineering and research project designed to analyse security events, identify suspicious network behaviour, investigate detected incidents, evaluate evidence reliability and enforce policy-based response decisions.

The framework explores evidence provenance, independent investigation challenges, uncertainty-aware assurance and governed autonomy.

Its central principle is:

> Investigate independently. Verify evidence. Challenge conclusions. Recognise uncertainty. Act only within authorised boundaries.

**Current implementation:** A Python-based detection and investigation backend operating on synthetic network events.

## Project Objectives

- Detect suspicious network behaviour using deterministic rules.
- Preserve traceability between incidents and their original events.
- Evaluate evidence completeness and provenance.
- Independently challenge investigation findings.
- Correlate related detection alerts into incidents.
- Coordinate investigation components through an orchestrator.
- Enforce deterministic response policies.
- Maintain persistent audit records of investigation decisions.

## Implemented Modules

### 1. Network Event Ingestion

- JSONL event ingestion.
- Input validation using Pydantic.
- Network event persistence using SQLite.
- Structured event normalisation.
- Batch event processing.

### 2. Detection Engine

- TCP SYN request analysis.
- SYN flood indicator detection.
- Port scan indicator detection.
- Automated alert generation.

### 3. Alert Correlation

- Groups related alerts using source IP and destination IP.
- Uses event timestamps for time-based correlation.
- Configurable 60-second correlation window.
- Separates alerts without timestamps.
- Preserves alert types, severity, destination ports and event timestamps.
- Creates correlated incident groups.

### 4. Evidence Management

- Evidence records linked to incidents.
- Original network event references.
- Evidence provenance tracking.
- Persistent evidence storage.
- Traceability between detection alerts and supporting network events.

### 5. Evidence Assurance

Evaluates:
- Evidence completeness.
- Linked and unlinked evidence.
- Evidence type diversity.
- Availability of independent corroboration.

### 6. Investigation Challenger

Identifies:
- Missing evidence.
- Single-source dependency.
- Incomplete provenance.
- Endpoint mismatches.

The challenger operates in read-only mode.

### 7. Investigation Orchestrator

Coordinates:
- Evidence assurance.
- Independent investigation challenges.
- Overall investigation assessment.
- Policy evaluation.

### 8. Policy Engine

- Deterministic action allowlist.
- Authorised lab environment checks.
- Explicit authorisation checks.
- Human approval requirement for high-impact endpoint isolation.

The current policy engine evaluates actions but does not execute response actions.

### 9. Audit Logging

- Persistent SQLite audit records.
- Investigation decision history.
- Actor and event tracking.
- Structured decision details.
- Read-only audit retrieval.

## Detection Rules

| Detection rule | Threshold | Severity |
|---|---|---|
| SYN Flood Indicator | 5 SYN events within 10 seconds | HIGH |
| Port Scan Indicator | 5 unique destination ports within 30 seconds | MEDIUM |

These rules generate suspicious-behaviour indicators, not confirmed attack verdicts.

## System Architecture

```text
             NETWORK EVENTS
                    |
                    v
             EVENT INGESTION
                    |
                    v
             INPUT VALIDATION
                    |
                    v
             DETECTION ENGINE
                    |
                    v
             ALERT CORRELATION
                    |
                    v
             INCIDENT CREATION
                    |
                    v
            EVIDENCE MANAGEMENT
                    |
                    v
        INVESTIGATION ORCHESTRATOR
                    |
             +------+------+
             |             |
             v             v
         ASSURANCE     CHALLENGER
             |             |
             +------+------+
                    |
                    v
             POLICY ENGINE
                    |
                    v
              AUDIT LOGGING
                    |
                    v
           INVESTIGATION REPORT
```

## Technology Stack

| Component | Technology |
|---|---|
| Programming language | Python |
| Backend framework | FastAPI |
| Data validation | Pydantic |
| Database | SQLite |
| ORM | SQLAlchemy |
| API documentation | Swagger / OpenAPI |
| Testing | pytest and Python unittest |
| Version control | Git and GitHub |
| Development environment | VS Code |

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | API information |
| GET | `/health` | Health check |
| POST | `/api/v1/events/analyse` | Analyse a network event |
| POST | `/api/v1/events/batch/analyse` | Analyse a batch of network events |
| POST | `/api/v1/incidents/{incident_id}/investigate` | Run and record an investigation |
| GET | `/api/v1/incidents/{incident_id}/investigation` | Retrieve investigation results |
| GET | `/api/v1/incidents/{incident_id}/audit` | Retrieve audit history |
| POST | `/api/v1/telemetry/zeek/ingest` | Ingest Zeek connection logs |
| POST | `/api/v1/telemetry/endpoint/ingest` | Ingest Windows endpoint telemetry |
| POST | `/api/v1/incidents/{incident_id}/evidence/telemetry` | Associate telemetry evidence with an incident |

Interactive API documentation is available at `/docs` while the backend is running.

## Database Design

The SQLite database currently contains four core tables:

- `network_events` — Original network event records.
- `telemetry_events` — Normalised network, Zeek and Windows endpoint telemetry records.
- `incidents` — Detected incident information.
- `evidence` — Evidence records and event references.
- `audit_logs` — Persistent investigation audit history.

Evidence records can reference their original network events, supporting traceability throughout the investigation process.

## Verification Results

### Detection and Correlation Baseline

- Synthetic events processed: 10.
- Detection indicators generated: 2.
- SYN flood indicator: Detected.
- Port scan indicator: Detected.
- Related alerts grouped using event timestamps.

### Investigation Baseline

Tested using Incident ID 3:

- Evidence records: 5.
- Original event links: 5/5.
- Assurance status: `EVIDENCE_LIMITED`.
- Challenge: `SINGLE_SOURCE_DEPENDENCY`.
- Overall status: `REQUIRES_HUMAN_REVIEW`.
- Execution mode: `READ_ONLY`.
- Response action authorised: `false`.

### Automated Tests

Latest recorded full test run:

**69 tests passed.**

Coverage includes:
- Detection.
- Alert correlation.
- Network event ingestion.
- Evidence and investigation reliability.
- Policy evaluation.
- Audit logging.
- API behaviour.

### Audit Verification

- Investigation POST created a persistent audit record.
- Investigation GET retrieved existing results.
- Audit GET retrieved stored history.
- Repeated GET requests did not create additional audit records.

### Reliability Improvements

- Detects duplicate evidence references using original event IDs.
- Identifies conflicting details associated with the same event reference.
- Tracks unique and duplicate evidence counts.
- Flags duplicate evidence for human review.
- Escalates uncertain investigations through the orchestrator.
- Prevents response authorisation when human review is required.
- Maintains read-only investigation behaviour.
- Preserves original event timestamps for alert correlation.

## Getting Started

### 1. Clone the repository

```bash
git clone https://github.com/MadhuManjhari-34/SENTINEL-X.git
cd SENTINEL-X
```

### 2. Create and activate a virtual environment

Windows PowerShell:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
```

### 3. Install backend dependencies

```powershell
python -m pip install -r backend/requirements.txt
```

### 4. Start the FastAPI backend

```powershell
python -m uvicorn backend.app.main:app --reload
```

### 5. Open API documentation

```text
http://127.0.0.1:8000/docs
```

### 6. Run automated tests

From the project root:

```powershell
python -m pytest -v
```

## Research Direction

SENTINEL X explores whether policy-governed autonomous investigation can improve cyber incident decision reliability under incomplete, noisy and contradictory telemetry.

Potential research questions include:

1. Does independent evidence challenge reduce incorrect investigation conclusions?
2. Does evidence sufficiency assessment improve decisions under incomplete telemetry?
3. Can constrained autonomy reduce investigation time without increasing unsafe actions?
4. How reliably can the framework handle contradictory evidence?

These are research questions under investigation, not yet validated contributions.

## Current Limitations

- Detection currently uses deterministic network rules.
- The current baseline uses synthetic network events.
- Windows endpoint telemetry ingestion is implemented using synthetic JSONL records for Windows Security event IDs 4624, 4625 and 4688.
- Evidence corroboration across multiple telemetry sources is not yet implemented.
- Investigation challenge logic uses deterministic checks.
- Policy evaluation is implemented, but actual response execution is not.
- Human approval is not yet backed by a complete authenticated approval workflow.
- Detection and investigation reliability require broader evaluation.

## Roadmap

- [x] Initial network anomaly detection.
- [x] FastAPI backend.
- [x] SQLite persistence.
- [x] Evidence provenance.
- [x] Evidence assurance baseline.
- [x] Investigation challenger baseline.
- [x] Investigation orchestration.
- [x] Deterministic policy evaluation.
- [x] Persistent audit logging.
- [x] API and regression testing baseline.
- [x] Time-based alert correlation baseline.
- [x] Original event evidence linking.
- [x] Missing-evidence reliability testing.
- [x] Contradictory-evidence testing.
- [x] Multi-source telemetry integration.
- [x] Improved policy and approval workflow.
- [x] Experimental evaluation and research validation.

## Security and Ethical Scope

SENTINEL X is developed for defensive cybersecurity research and authorised laboratory environments.

The project uses synthetic or explicitly authorised data. It does not grant unrestricted execution privileges or authorise actions against external systems.

## Version

**0.4.0 — Governed Investigation and Audit Backend**

Repository: https://github.com/MadhuManjhari-34/SENTINEL-X