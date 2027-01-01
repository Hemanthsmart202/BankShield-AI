from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    FiniteFloat,
    field_validator,
)

AttributeKey = Annotated[
    str,
    Field(min_length=1, max_length=64),
]

AttributeString = Annotated[
    str,
    Field(max_length=500),
]

AttributeValue = (
    AttributeString | int | FiniteFloat | bool | None
)


class SecurityEvent(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    event_id: Annotated[
        str,
        Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$"),
    ]

    schema_version: Literal["1.0"]

    event_type: Literal["FIREWALL_BREACH_SUSPECTED"]

    source_id: Annotated[
        str,
        Field(min_length=1, max_length=128),
    ]

    observed_at: datetime
    received_at: datetime

    severity: Literal[
        "informational",
        "low",
        "medium",
        "high",
        "critical",
    ]

    description: Annotated[
        str,
        Field(min_length=1, max_length=1000),
    ]

    source_asset: Annotated[
        str,
        Field(min_length=1, max_length=128),
    ]

    target_asset: Annotated[
        str,
        Field(min_length=1, max_length=128),
    ]

    correlation_id: Annotated[
        str,
        Field(min_length=1, max_length=64),
    ]

    evidence_refs: Annotated[
        list[Annotated[str, Field(min_length=1, max_length=128)]],
        Field(max_length=20),
    ] = Field(default_factory=list)

    attributes: Annotated[
        dict[AttributeKey, AttributeValue],
        Field(max_length=50),
    ] = Field(default_factory=dict)

    @field_validator("observed_at", "received_at")
    @classmethod
    def validate_utc_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() != UTC.utcoffset(value):
            raise ValueError("Timestamp must use UTC timezone")

        return value
