
import re
from datetime import datetime
from ipaddress import ip_address
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class ThreatIndicatorCreate(BaseModel):
    """Validated threat intelligence indicator."""

    model_config = ConfigDict(extra="forbid")

    indicator_type: Literal["IP", "DOMAIN", "URL", "HASH"]
    indicator_value: str = Field(min_length=1, max_length=512)

    source_name: str = Field(min_length=1, max_length=100)
    source_url: str | None = Field(default=None, max_length=512)

    confidence: int | None = Field(default=None, ge=0, le=100)

    first_seen: datetime | None = None
    last_seen: datetime | None = None
    expires_at: datetime | None = None

    @field_validator("indicator_value")
    @classmethod
    def normalise_indicator(cls, value: str) -> str:
        return value.strip()

    @field_validator("source_name")
    @classmethod
    def validate_source_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Source name cannot be empty")
        return value

    @model_validator(mode="after")
    def validate_indicator(self):
        value = self.indicator_value
        indicator_type = self.indicator_type

        if indicator_type == "IP":
            try:
                self.indicator_value = str(ip_address(value))
            except ValueError as exc:
                raise ValueError("Invalid IP address") from exc

        elif indicator_type == "DOMAIN":
            domain = value.rstrip(".").lower()

            if len(domain) > 253 or not domain:
                raise ValueError("Invalid domain length")

            labels = domain.split(".")
            label_pattern = re.compile(
                r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
            )

            if len(labels) < 2 or any(
                not label_pattern.fullmatch(label)
                for label in labels
            ):
                raise ValueError("Invalid domain name")

            self.indicator_value = domain

        elif indicator_type == "URL":
            parsed = urlsplit(value)

            if (
                parsed.scheme not in ("http", "https")
                or not parsed.hostname
            ):
                raise ValueError("Invalid HTTP or HTTPS URL")

            try:
                parsed.port
            except ValueError as exc:
                raise ValueError("Invalid URL port") from exc

        elif indicator_type == "HASH":
            value = value.lower()

            valid_hash = (
                (len(value) == 32 and re.fullmatch(r"[a-f0-9]{32}", value))
                or (len(value) == 40 and re.fullmatch(r"[a-f0-9]{40}", value))
                or (len(value) == 64 and re.fullmatch(r"[a-f0-9]{64}", value))
            )

            if not valid_hash:
                raise ValueError("Invalid MD5, SHA-1 or SHA-256 hash")

            self.indicator_value = value

        for timestamp_name in ("first_seen", "last_seen", "expires_at"):
            timestamp = getattr(self, timestamp_name)

            if timestamp is not None and timestamp.tzinfo is None:
                raise ValueError(
                    f"{timestamp_name} must include timezone information"
                )

        return self
