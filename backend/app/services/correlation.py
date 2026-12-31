
from collections import defaultdict
from datetime import datetime
from typing import Any


SEVERITY_RANK = {
    "INFO": 1,
    "LOW": 2,
    "MEDIUM": 3,
    "HIGH": 4,
    "CRITICAL": 5,
}

CORRELATION_WINDOW_SECONDS = 60


def correlate_alerts(
    alerts: list[dict[str, Any]],
    correlation_window: int = CORRELATION_WINDOW_SECONDS,
) -> list[dict[str, Any]]:
    """
    Group alerts by source, destination and event time.

    Alerts without event timestamps are grouped separately
    using their IP pair.
    """

    if correlation_window <= 0:
        raise ValueError("Correlation window must be positive.")

    grouped_pairs = defaultdict(list)

    for alert in alerts:
        key = (
            alert["source_ip"],
            alert["destination_ip"],
        )
        grouped_pairs[key].append(alert)

    correlated_incidents = []

    for (source_ip, destination_ip), related_alerts in grouped_pairs.items():
        timed_alerts = []
        untimed_alerts = []

        for alert in related_alerts:
            timestamps = alert.get("event_timestamps", [])

            if timestamps:
                parsed_times = sorted(
                    datetime.fromisoformat(timestamp)
                    for timestamp in timestamps
                )
                timed_alerts.append((alert, parsed_times))
            else:
                untimed_alerts.append(alert)

        # Build rolling time-based groups.
        time_groups = []

        for alert, timestamps in sorted(
            timed_alerts,
            key=lambda item: item[1][0],
        ):
            alert_start = timestamps[0]
            alert_end = timestamps[-1]

            if not time_groups:
                time_groups.append({
                    "start": alert_start,
                    "end": alert_end,
                    "alerts": [alert],
                })
                continue

            current_group = time_groups[-1]

            gap_seconds = (
                alert_start - current_group["end"]
            ).total_seconds()

            if gap_seconds <= correlation_window:
                current_group["alerts"].append(alert)
                current_group["end"] = max(
                    current_group["end"],
                    alert_end,
                )
            else:
                time_groups.append({
                    "start": alert_start,
                    "end": alert_end,
                    "alerts": [alert],
                })

        # Keep alerts without timestamps in a separate group.
        if untimed_alerts:
            time_groups.append({
                "start": None,
                "alerts": untimed_alerts,
            })

        for group in time_groups:
            group_alerts = group["alerts"]

            alert_types = sorted({
                alert["type"]
                for alert in group_alerts
            })

            highest_severity = max(
                (
                    alert["severity"]
                    for alert in group_alerts
                ),
                key=lambda severity: SEVERITY_RANK.get(severity, 0),
            )

            destination_ports = set()
            event_timestamps = set()

            for alert in group_alerts:
                if alert.get("destination_port") is not None:
                    destination_ports.add(
                        alert["destination_port"]
                    )

                destination_ports.update(
                    alert.get("ports_contacted", [])
                )

                event_timestamps.update(
                    alert.get("event_timestamps", [])
                )

            correlated_incidents.append({
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "severity": highest_severity,
                "incident_types": alert_types,
                "destination_ports": sorted(destination_ports),
                "alert_count": len(group_alerts),
                "event_timestamps": sorted(event_timestamps),
                "alerts": group_alerts,
                "description": (
                    f"{len(group_alerts)} related alert(s) detected "
                    f"from {source_ip} to {destination_ip}."
                ),
            })

    return correlated_incidents
