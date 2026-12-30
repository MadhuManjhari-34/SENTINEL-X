
from fastapi import FastAPI, HTTPException

from backend.app.schemas.events import EventBatch, NetworkEvent
from backend.app.services.ingestion import analyse_network_events

app = FastAPI(
    title="SENTINEL X",
    description="Governed Autonomous Cyber Defence Platform",
    version="0.1.0",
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
def analyse_single_event(event: NetworkEvent):
    try:
        return analyse_network_events([event])
    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Event analysis failed: {str(error)}",
        )


@app.post("/api/v1/events/batch/analyse")
def analyse_event_batch(batch: EventBatch):
    try:
        return analyse_network_events(batch.events)
    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Batch analysis failed: {str(error)}",
        )
