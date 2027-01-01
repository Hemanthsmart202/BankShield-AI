from dataclasses import dataclass
from datetime import datetime
from threading import Lock
from typing import Literal

from bankshield.event_schemas import SecurityEvent


class SourceIdentityMismatchError(Exception):
    """Raised when an event does not match its authenticated source."""


class EventConflictError(Exception):
    """Raised when an event ID is reused with different event data."""


class EventStoreCapacityError(Exception):
    """Raised when the in-memory event store reaches its configured limit."""


@dataclass(frozen=True, slots=True)
class IngestionContext:
    """Trusted identity supplied by a future authentication layer."""

    tenant_id: str
    source_id: str

    def __post_init__(self) -> None:
        if not self.tenant_id or not self.tenant_id.strip():
            raise ValueError("Tenant ID cannot be empty")

        if self.tenant_id != self.tenant_id.strip():
            raise ValueError("Tenant ID cannot contain surrounding whitespace")

        if len(self.tenant_id) > 128:
            raise ValueError("Tenant ID cannot exceed 128 characters")

        if not self.source_id or not self.source_id.strip():
            raise ValueError("Source ID cannot be empty")

        if self.source_id != self.source_id.strip():
            raise ValueError("Source ID cannot contain surrounding whitespace")

        if len(self.source_id) > 128:
            raise ValueError("Source ID cannot exceed 128 characters")


@dataclass(frozen=True, slots=True)
class IngestionResult:
    status: Literal["accepted", "duplicate"]
    event: SecurityEvent


class InMemoryEventStore:
    """Development-only event store with tenant-scoped event IDs."""

    def list_events(
        self,
        tenant_id: str,
        source_id: str,
        limit: int = 100,
        offset: int = 0,
        severity: str | None = None,
        from_date: datetime | None = None,
        to_date: datetime | None = None,
    ) -> tuple[list[SecurityEvent], int]:
        """Return paginated events scoped to one tenant and source."""

        if limit < 1 or limit > 100:
            raise ValueError("Limit must be between 1 and 100")
        if offset < 0:
            raise ValueError("Offset cannot be negative")

        with self._lock:
            matching_events = [
                event
                for (stored_tenant_id, _), event in self._events.items()
                if stored_tenant_id == tenant_id
                and event.source_id == source_id
                and (severity is None or event.severity == severity)
                and (from_date is None or event.observed_at >= from_date)
                and (to_date is None or event.observed_at <= to_date)
            ]

            matching_events.sort(
                key=lambda event: (event.observed_at, event.event_id),
                reverse=True,
            )

            total = len(matching_events)
            page = matching_events[offset : offset + limit]

            return [event.model_copy(deep=True) for event in page], total

    def __init__(self, max_events: int = 10_000) -> None:
        if max_events < 1:
            raise ValueError("max_events must be at least 1")

        self._events: dict[tuple[str, str], SecurityEvent] = {}
        self._max_events = max_events
        self._lock = Lock()

    def ingest(
        self,
        event: SecurityEvent,
        context: IngestionContext,
    ) -> IngestionResult:
        if event.source_id != context.source_id:
            raise SourceIdentityMismatchError(
                "Event source does not match authenticated source"
            )

        key = (context.tenant_id, event.event_id)

        with self._lock:
            existing = self._events.get(key)

            if existing is not None:
                if existing.model_dump() != event.model_dump():
                    raise EventConflictError(
                        "Event ID already exists with different event data"
                    )

                return IngestionResult(
                    status="duplicate",
                    event=existing.model_copy(deep=True),
                )

            if len(self._events) >= self._max_events:
                raise EventStoreCapacityError("In-memory event store capacity reached")

            stored_event = event.model_copy(deep=True)
            self._events[key] = stored_event

            return IngestionResult(
                status="accepted",
                event=stored_event.model_copy(deep=True),
            )

    def count(self, tenant_id: str) -> int:
        with self._lock:
            return sum(
                1
                for stored_tenant_id, _ in self._events
                if stored_tenant_id == tenant_id
            )
