from datetime import datetime
from typing import Any, Literal
from ipaddress import ip_address

from pydantic import BaseModel, Field, ConfigDict, field_validator


class NetworkEvent(BaseModel):
    """Validated network security event."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime
    source_ip: str
    destination_ip: str
    destination_port: int = Field(ge=1, le=65535)
    protocol: Literal["TCP", "UDP", "ICMP"]
    flags: str | None = None

    @field_validator("timestamp")
    @classmethod
    def ensure_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("Timestamp must include timezone information")
        return value

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip(cls, value: str) -> str:
        from ipaddress import ip_address

        return str(ip_address(value))


class EventBatch(BaseModel):
    """A batch of network events."""

    events: list[NetworkEvent] = Field(min_length=1, max_length=1000)

class TelemetryEvent(BaseModel):
    """Common validated schema for multi-source telemetry."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime

    source_type: Literal[
        "NETWORK",
        "ENDPOINT",
        "THREAT_INTEL",
    ]

    source_vendor: str = Field(min_length=1, max_length=50)
    event_type: str = Field(min_length=1, max_length=100)

    source_ip: str | None = None
    destination_ip: str | None = None
    destination_port: int | None = Field(
        default=None,
        ge=1,
        le=65535,
    )

    protocol: str | None = None

    raw_data: dict[str, Any]

    @field_validator("timestamp")
    @classmethod
    def ensure_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError(
                "Timestamp must include timezone information"
            )
        return value

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(ip_address(value))

class ZeekIngestionRequest(BaseModel):
    file_name: str = Field(min_length=1, max_length=100)


class EvidenceAssociationRequest(BaseModel):
    telemetry_event_id: int = Field(gt=0)


class NetworkEvidenceAssociationRequest(BaseModel):
    event_id: int = Field(gt=0)    

class EndpointIngestionRequest(BaseModel):
    file_name: str = Field(min_length=1, max_length=100)