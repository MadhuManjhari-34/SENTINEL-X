
import json
from pathlib import Path

from backend.app.schemas.events import TelemetryEvent


WINDOWS_EVENT_TYPES = {
    4624: "LOGON_SUCCESS",
    4625: "LOGON_FAILURE",
    4688: "PROCESS_CREATION",
}


def parse_windows_endpoint_event(raw: dict) -> TelemetryEvent:
    if not isinstance(raw, dict):
        raise ValueError("Endpoint record must be a JSON object")

    event_id = int(raw["event_id"])

    if event_id not in WINDOWS_EVENT_TYPES:
        raise ValueError(f"Unsupported Windows event ID: {event_id}")

    return TelemetryEvent(
        timestamp=raw["timestamp"],
        source_type="ENDPOINT",
        source_vendor="WINDOWS_SECURITY",
        event_type=WINDOWS_EVENT_TYPES[event_id],
        source_ip=raw.get("source_ip"),
        destination_ip=raw.get("destination_ip"),
        raw_data=raw,
    )


def parse_windows_endpoint_jsonl(
    file_path: str | Path,
) -> list[TelemetryEvent]:

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(
            f"Endpoint log file not found: {path}"
        )

    events = []

    with path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            try:
                raw = json.loads(line)
                event = parse_windows_endpoint_event(raw)
                events.append(event)

            except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                raise ValueError(
                    f"Invalid endpoint record at line {line_number}: {exc}"
                ) from exc

    return events
