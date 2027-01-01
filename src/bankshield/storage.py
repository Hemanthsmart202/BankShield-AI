import json
import os
import sqlite3
import stat
from contextlib import closing
from datetime import datetime
from pathlib import Path

from bankshield.event_ingestion import (
    EventConflictError,
    IngestionContext,
    IngestionResult,
    SourceIdentityMismatchError,
)
from bankshield.event_schemas import SecurityEvent

SCHEMA_VERSION = 1


class SQLiteEventStore:
    """Persistent SQLite event store with tenant-scoped event IDs."""

    def __init__(self, database_path: str) -> None:
        if not isinstance(database_path, str) or not database_path.strip():
            raise ValueError("Database path cannot be empty")

        if database_path == ":memory:":
            raise ValueError("SQLiteEventStore requires a file-backed database")

        self.database_path = Path(database_path)

        self.database_path.parent.mkdir(
            parents=True,
            exist_ok=True,
            mode=0o700,
        )

        directory_mode = stat.S_IMODE(self.database_path.parent.stat().st_mode)

        if directory_mode & 0o077:
            raise PermissionError(
                "Database directory permissions must be restricted to the owner"
            )

        self._initialise_database()

        os.chmod(self.database_path, 0o600)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.database_path,
            timeout=10,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def _initialise_database(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")

            with connection:
                connection.execute("BEGIN IMMEDIATE")

                current_version = connection.execute("PRAGMA user_version").fetchone()[
                    0
                ]

                if current_version > SCHEMA_VERSION:
                    raise RuntimeError(
                        "Database schema version is newer than "
                        "this application supports"
                    )

                if current_version == 0:
                    connection.execute(
                        """
                        CREATE TABLE IF NOT EXISTS security_events (
                            tenant_id TEXT NOT NULL,
                            event_id TEXT NOT NULL,
                            source_id TEXT NOT NULL,
                            event_json TEXT NOT NULL,
                            PRIMARY KEY (tenant_id, event_id)
                        )
                        """
                    )

                    connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

                elif current_version != SCHEMA_VERSION:
                    raise RuntimeError(
                        f"Unsupported database schema version: {current_version}"
                    )

    def ingest(
        self,
        event: SecurityEvent,
        context: IngestionContext,
    ) -> IngestionResult:
        if event.source_id != context.source_id:
            raise SourceIdentityMismatchError(
                "Event source does not match authenticated source"
            )

        event_json = json.dumps(
            event.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )

        with closing(self._connect()) as connection:
            with connection:
                connection.execute("BEGIN IMMEDIATE")

                existing = connection.execute(
                    """
                    SELECT event_json
                    FROM security_events
                    WHERE tenant_id = ? AND event_id = ?
                    """,
                    (context.tenant_id, event.event_id),
                ).fetchone()

                if existing is not None:
                    if existing["event_json"] != event_json:
                        raise EventConflictError(
                            "Event ID already exists with different event data"
                        )

                    return IngestionResult(
                        status="duplicate",
                        event=SecurityEvent.model_validate_json(existing["event_json"]),
                    )

                connection.execute(
                    """
                    INSERT INTO security_events (
                        tenant_id,
                        event_id,
                        source_id,
                        event_json
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        context.tenant_id,
                        event.event_id,
                        event.source_id,
                        event_json,
                    ),
                )

        return IngestionResult(
            status="accepted",
            event=event.model_copy(deep=True),
        )

    def count(self, tenant_id: str) -> int:
        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT COUNT(*)
                FROM security_events
                WHERE tenant_id = ?
                """,
                (tenant_id,),
            ).fetchone()

        return int(row[0])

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

        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT event_json
                FROM security_events
                WHERE tenant_id = ? AND source_id = ?
                """,
                (tenant_id, source_id),
            ).fetchall()

        matching_events = []

        for row in rows:
            event = SecurityEvent.model_validate_json(row["event_json"])

            if severity is not None and event.severity != severity:
                continue

            if from_date is not None and event.observed_at < from_date:
                continue

            if to_date is not None and event.observed_at > to_date:
                continue

            matching_events.append(event)

        matching_events.sort(
            key=lambda event: (event.observed_at, event.event_id),
            reverse=True,
        )

        total = len(matching_events)
        page = matching_events[offset : offset + limit]

        return [event.model_copy(deep=True) for event in page], total
