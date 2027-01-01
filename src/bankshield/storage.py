import json
import sqlite3
from contextlib import closing
from pathlib import Path

from bankshield.event_ingestion import (
    EventConflictError,
    IngestionContext,
    IngestionResult,
    SourceIdentityMismatchError,
)
from bankshield.event_schemas import SecurityEvent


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
        )

        self._initialise_database()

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
