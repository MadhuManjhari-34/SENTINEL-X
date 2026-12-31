
import json
from pathlib import Path
from collections import defaultdict
from datetime import datetime


# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_FILE = BASE_DIR / "data" / "network_events.jsonl"
REPORT_FILE = BASE_DIR / "reports" / "incident_report.json"

# Detection thresholds
SYN_FLOOD_THRESHOLD = 5
SYN_FLOOD_WINDOW = 10

PORT_SCAN_THRESHOLD = 5
PORT_SCAN_WINDOW = 30


def load_network_events():
    """Read network events from a JSONL file."""
    events = []

    with open(DATA_FILE, "r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON on line {line_number}: {error}"
                )

    return events


def detect_syn_flood(events):
    """Detect repeated SYN requests to the same destination."""
    grouped_events = defaultdict(list)

    for event in events:
        if event.get("protocol") != "TCP":
            continue

        if event.get("flags") != "SYN":
            continue

        key = (
            event["source_ip"],
            event["destination_ip"],
            event["destination_port"]
        )

        timestamp = datetime.fromisoformat(event["timestamp"])
        grouped_events[key].append(timestamp)

    alerts = []

    for key, timestamps in grouped_events.items():
        timestamps.sort()

        for index, start_time in enumerate(timestamps):
            count = sum(
                1 for timestamp in timestamps[index:]
                if (timestamp - start_time).total_seconds()
                <= SYN_FLOOD_WINDOW
            )

            if count >= SYN_FLOOD_THRESHOLD:
                alerts.append({
                    "type": "SYN_FLOOD_INDICATOR",
                    "event_timestamps": [
                        timestamp.isoformat()
                        for timestamp in timestamps[index:]
                        if (timestamp - start_time).total_seconds()
                        <= SYN_FLOOD_WINDOW
                    ],
                    "severity": "HIGH",
                    "source_ip": key[0],
                    "destination_ip": key[1],
                    "destination_port": key[2],
                    "syn_count": count,
                    "window_seconds": SYN_FLOOD_WINDOW,
                    "description": "Repeated TCP SYN requests detected."
                })
                break

    return alerts


def detect_port_scan(events):
    """Detect multiple destination ports contacted by one source."""
    grouped_events = defaultdict(list)

    for event in events:
        if event.get("protocol") != "TCP":
            continue

        if event.get("flags") != "SYN":
            continue

        key = (event["source_ip"], event["destination_ip"])

        grouped_events[key].append({
            "timestamp": datetime.fromisoformat(event["timestamp"]),
            "port": event["destination_port"]
        })

    alerts = []

    for key, records in grouped_events.items():
        records.sort(key=lambda record: record["timestamp"])

        for index, start_record in enumerate(records):
            window_records = [
                record for record in records[index:]
                if (record["timestamp"] - start_record["timestamp"])
                .total_seconds() <= PORT_SCAN_WINDOW
            ]

            unique_ports = sorted({
                record["port"] for record in window_records
            })

            if len(unique_ports) >= PORT_SCAN_THRESHOLD:
                alerts.append({
                    "type": "PORT_SCAN_INDICATOR",
                    "event_timestamps": [
                        record["timestamp"].isoformat()
                        for record in window_records
                    ],
                    "severity": "MEDIUM",
                    "source_ip": key[0],
                    "destination_ip": key[1],
                    "ports_contacted": unique_ports,
                    "unique_port_count": len(unique_ports),
                    "window_seconds": PORT_SCAN_WINDOW,
                    "description": "Multiple destination ports contacted."
                })
                break

    return alerts


def main():
    print("\nSENTINEL X NETWORK ANALYSIS")
    print("---------------------------")

    events = load_network_events()

    alerts = []
    alerts.extend(detect_syn_flood(events))
    alerts.extend(detect_port_scan(events))

    report = {
        "project": "SENTINEL X",
        "events_processed": len(events),
        "alerts_generated": len(alerts),
        "alerts": alerts
    }

    REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(REPORT_FILE, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print(f"Events processed: {len(events)}")
    print(f"Alerts generated: {len(alerts)}")

    for alert in alerts:
        print(
            f"\n{alert['severity']} "
            f"{alert['type']} "
            f"{alert['source_ip']}"
        )

    print(f"\nReport saved: {REPORT_FILE.relative_to(BASE_DIR)}")


if __name__ == "__main__":
    main()
