
from collections import Counter

from backend.app.schemas.events import NetworkEvent
from src.detector import detect_syn_flood, detect_port_scan


def analyse_network_events(events: list[NetworkEvent]) -> dict:
    """Analyse validated events using the existing detection engine."""

    normalised_events = [
        event.model_dump(mode="json", exclude_none=True)
        for event in events
    ]

    alerts = []
    alerts.extend(detect_syn_flood(normalised_events))
    alerts.extend(detect_port_scan(normalised_events))

    severity_counts = Counter(
        alert["severity"] for alert in alerts
    )

    return {
        "events_processed": len(normalised_events),
        "alerts_generated": len(alerts),
        "severity_summary": dict(severity_counts),
        "alerts": alerts,
    }
