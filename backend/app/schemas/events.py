
from datetime import datetime, timezone
from typing import Literal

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
