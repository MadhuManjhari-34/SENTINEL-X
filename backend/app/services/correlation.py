
from collections import defaultdict
from datetime import datetime
from ipaddress import ip_address
from typing import Any


SEVERITY_RANK = {
    "INFO": 1,
    "LOW": 2,
    "MEDIUM": 3,
    "HIGH": 4,
    "CRITICAL": 5,
}

CORRELATION_WINDOW_SECONDS = 60


def _validate_ip(value: str, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a valid IP address.")

    try:
        return str(ip_address(value))
    except ValueError as exc:
        raise ValueError(
            f"Invalid {field}: {value}"
        ) from exc


def _parse_timestamps(alert: dict[str, Any]) -> list[datetime]:
    timestamps = alert.get("event_timestamps", [])

    if not isinstance(timestamps, list):
        raise ValueError("event_timestamps must be a list.")

    parsed = []

    for timestamp in timestamps:
        if not isinstance(timestamp, str):
            raise ValueError("Event timestamps must be strings.")

        try:
            parsed.append(datetime.fromisoformat(timestamp))
        except ValueError as exc:
            raise ValueError(
                f"Invalid event timestamp: {timestamp}"
            ) from exc

    # Avoid mixing timezone-aware and timezone-naive values.
    if parsed:
        awareness = {value.utcoffset() is not None for value in parsed}

        if len(awareness) > 1:
            raise ValueError(
                "Cannot mix timezone-aware and timezone-naive timestamps."
            )

    return sorted(parsed)


def correlate_alerts(
    alerts: list[dict[str, Any]],
    correlation_window: int = CORRELATION_WINDOW_SECONDS,
) -> list[dict[str, Any]]:
    """
    Group alerts by source, destination and protocol.

    Timed alerts use rolling time-window correlation.
    Untimed alerts remain in separate groups.

    Correlation indicates related observations, not proof
    of a confirmed security incident.
    """

    if correlation_window <= 0:
        raise ValueError("Correlation window must be positive.")

    grouped_pairs = defaultdict(list)

    for alert in alerts:
        if not isinstance(alert, dict):
            raise ValueError("Every alert must be a dictionary.")

        source_ip = _validate_ip(
            alert.get("source_ip"),
            "source_ip",
        )

        destination_ip = _validate_ip(
            alert.get("destination_ip"),
            "destination_ip",
        )

        protocol = str(alert.get("protocol", "UNKNOWN")).upper()

        if protocol not in {"TCP", "UDP", "ICMP", "UNKNOWN"}:
            raise ValueError(f"Unsupported protocol: {protocol}")

        severity = str(alert.get("severity", "")).upper()

        if severity not in SEVERITY_RANK:
            raise ValueError(f"Unsupported severity: {severity}")

        key = (source_ip, destination_ip, protocol)

        grouped_pairs[key].append(alert)

    correlated_incidents = []

    for (
        source_ip,
        destination_ip,
        protocol,
    ), related_alerts in grouped_pairs.items():

        timed_alerts = []
        untimed_alerts = []

        for alert in related_alerts:
            timestamps = _parse_timestamps(alert)

            if timestamps:
                timed_alerts.append((alert, timestamps))
            else:
                untimed_alerts.append(alert)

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
                    "timed": True,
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
                    "timed": True,
                })

        if untimed_alerts:
            time_groups.append({
                "start": None,
                "end": None,
                "alerts": untimed_alerts,
                "timed": False,
            })

        for group in time_groups:
            group_alerts = group["alerts"]

            alert_types = sorted({
                alert["type"]
                for alert in group_alerts
            })

            highest_severity = max(
                (
                    str(alert["severity"]).upper()
                    for alert in group_alerts
                ),
                key=lambda severity: SEVERITY_RANK[severity],
            )

            destination_ports = set()
            event_timestamps = set()

            for alert in group_alerts:
                port = alert.get("destination_port")

                if port is not None:
                    if not isinstance(port, int) or not 1 <= port <= 65535:
                        raise ValueError(
                            f"Invalid destination port: {port}"
                        )
                    destination_ports.add(port)

                ports_contacted = alert.get("ports_contacted", [])

                if not isinstance(ports_contacted, list):
                    raise ValueError("ports_contacted must be a list.")

                for contacted_port in ports_contacted:
                    if (
                        not isinstance(contacted_port, int)
                        or not 1 <= contacted_port <= 65535
                    ):
                        raise ValueError(
                            f"Invalid contacted port: {contacted_port}"
                        )
                    destination_ports.add(contacted_port)

                event_timestamps.update(
                    alert.get("event_timestamps", [])
                )

            correlated_incidents.append({
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "protocol": protocol,
                "severity": highest_severity,
                "incident_types": alert_types,
                "destination_ports": sorted(destination_ports),
                "alert_count": len(group_alerts),
                "event_timestamps": sorted(event_timestamps),
                "correlation_method": (
                    "ROLLING_TIME_WINDOW"
                    if group["timed"]
                    else "IP_PROTOCOL_GROUPING_UNTIMED"
                ),
                "correlation_window_seconds": correlation_window,
                "correlation_explanation": (
                    "Alerts share source IP, destination IP and protocol "
                    "and satisfy the rolling time-window condition."
                    if group["timed"]
                    else
                    "Alerts share source IP, destination IP and protocol, "
                    "but timestamps are unavailable. Temporal correlation "
                    "has not been established."
                ),
                "alerts": group_alerts,
                "description": (
                    f"{len(group_alerts)} related alert(s) detected "
                    f"from {source_ip} to {destination_ip} "
                    f"using {protocol}."
                ),
            })

    return correlated_incidents
