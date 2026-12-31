import json
from datetime import datetime, timezone
from pathlib import Path

from backend.app.schemas.events import TelemetryEvent


def parse_zeek_connection(raw: dict) -> TelemetryEvent:
    """Convert a Zeek connection record into common telemetry."""

    timestamp = datetime.fromtimestamp(
        float(raw["ts"]),
        tz=timezone.utc,
    )

    return TelemetryEvent(
        timestamp=timestamp,
        source_type="NETWORK",
        source_vendor="ZEEK",
        event_type="CONNECTION",
        source_ip=raw.get("id.orig_h"),
        destination_ip=raw.get("id.resp_h"),
        destination_port=raw.get("id.resp_p"),
        protocol=raw.get("proto"),
        raw_data=raw,
    )


def parse_zeek_jsonl(file_path: str | Path) -> list[TelemetryEvent]:
    """Read Zeek JSONL connection logs."""

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(
            f"Zeek log file not found: {path}"
        )

    events = []

    with path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            try:
                raw = json.loads(line)

                event = parse_zeek_connection(raw)
                events.append(event)

            except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                raise ValueError(
                    f"Invalid Zeek record at line {line_number}: {exc}"
                ) from exc

    return events