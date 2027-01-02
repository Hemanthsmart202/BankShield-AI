import json
import os
import sqlite3
import stat
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from bankshield.alert_schemas import SecurityAlert
from bankshield.event_ingestion import (
    EventConflictError,
    IngestionContext,
    IngestionResult,
    SourceIdentityMismatchError,
)
from bankshield.event_schemas import SecurityEvent

SCHEMA_VERSION = 4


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
        """Open a configured SQLite database connection."""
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
                    connection.execute("PRAGMA user_version = 1")
                    current_version = 1

                if current_version == 1:
                    self._migrate_v1_to_v2(connection)
                    connection.execute("PRAGMA user_version = 2")
                    current_version = 2

                if current_version == 2:
                    self._migrate_v2_to_v3(connection)
                    connection.execute("PRAGMA user_version = 3")
                    current_version = 3
                if current_version == 3:
                    self._migrate_v3_to_v4(connection)
                    connection.execute("PRAGMA user_version = 4")
                    current_version = 4
                if current_version != SCHEMA_VERSION:
                    raise RuntimeError(
                        f"Unsupported database schema version: {current_version}"
                    )

    def _migrate_v3_to_v4(self, connection: sqlite3.Connection) -> None:

        connection.execute(
            """
            CREATE TABLE alert_investigation_notes (
                tenant_id TEXT NOT NULL,
                note_id TEXT NOT NULL,
                alert_id TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                note TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, note_id),
                FOREIGN KEY (tenant_id, alert_id)
                    REFERENCES security_alerts (tenant_id, alert_id)
                    ON DELETE RESTRICT
            )
            """
        )

        connection.execute(
            """
            CREATE INDEX idx_investigation_notes_tenant_alert_created
            ON alert_investigation_notes (
                tenant_id, alert_id, created_at, note_id
            )
            """
        )

        connection.execute(
            """
            CREATE TRIGGER investigation_notes_prevent_update
            BEFORE UPDATE ON alert_investigation_notes
            BEGIN
                SELECT RAISE(ABORT, 'Investigation notes cannot be modified');
            END;
            """
        )

        connection.execute(
            """
            CREATE TRIGGER investigation_notes_prevent_delete
            BEFORE DELETE ON alert_investigation_notes
            BEGIN
                SELECT RAISE(ABORT, 'Investigation notes cannot be deleted');
            END;
            """
        )

    def _migrate_v1_to_v2(self, connection: sqlite3.Connection) -> None:
        """Create alert investigation and detection processing tables."""

        connection.execute(
            """
            CREATE TABLE security_alerts (
                tenant_id TEXT NOT NULL,
                alert_id TEXT NOT NULL,
                schema_version TEXT NOT NULL CHECK (schema_version = '1.0'),
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT NOT NULL CHECK (
                    severity IN (
                        'informational', 'low', 'medium', 'high', 'critical'
                    )
                ),
                confidence REAL NOT NULL CHECK (
                    confidence >= 0.0 AND confidence <= 1.0
                ),
                status TEXT NOT NULL CHECK (
                    status IN ('open', 'investigating', 'resolved', 'dismissed')
                ),
                evidence_refs_json TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, alert_id)
            )
            """
        )

        connection.execute(
            """
            CREATE TABLE alert_events (
                tenant_id TEXT NOT NULL,
                alert_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                PRIMARY KEY (tenant_id, alert_id, event_id),
                FOREIGN KEY (tenant_id, alert_id)
                    REFERENCES security_alerts (tenant_id, alert_id)
                    ON DELETE CASCADE,
                FOREIGN KEY (tenant_id, event_id)
                    REFERENCES security_events (tenant_id, event_id)
                    ON DELETE RESTRICT
            )
            """
        )

        connection.execute(
            """
            CREATE TABLE alert_audit_log (
                tenant_id TEXT NOT NULL,
                audit_id TEXT NOT NULL,
                alert_id TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                action TEXT NOT NULL,
                previous_status TEXT,
                new_status TEXT,
                note TEXT,
                created_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, audit_id),
                FOREIGN KEY (tenant_id, alert_id)
                    REFERENCES security_alerts (tenant_id, alert_id)
                    ON DELETE RESTRICT
            )
            """
        )

        connection.execute(
            """
            CREATE TABLE detection_outbox (
                tenant_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending' CHECK (
                    status IN ('pending', 'processing', 'completed', 'failed')
                ),
                attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
                available_at TEXT NOT NULL,
                locked_at TEXT,
                last_error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, event_id),
                FOREIGN KEY (tenant_id, event_id)
                    REFERENCES security_events (tenant_id, event_id)
                    ON DELETE RESTRICT
            )
            """
        )

        connection.execute(
            """
            CREATE INDEX idx_security_alerts_tenant_status_created
            ON security_alerts (tenant_id, status, created_at)
            """
        )

        connection.execute(
            """
            CREATE INDEX idx_alert_events_tenant_event
            ON alert_events (tenant_id, event_id)
            """
        )

        connection.execute(
            """
            CREATE INDEX idx_detection_outbox_status_available
            ON detection_outbox (status, available_at)
            """
        )

    def _migrate_v2_to_v3(self, connection: sqlite3.Connection) -> None:
        """Protect investigation audit records from modification or deletion."""

        connection.execute(
            """
            CREATE TRIGGER audit_log_prevent_update
            BEFORE UPDATE ON alert_audit_log
            BEGIN
                SELECT RAISE(ABORT, 'Audit records cannot be modified');
            END;
            """
        )

        connection.execute(
            """
            CREATE TRIGGER audit_log_prevent_delete
            BEFORE DELETE ON alert_audit_log
            BEGIN
                SELECT RAISE(ABORT, 'Audit records cannot be deleted');
            END;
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

    def create_alert(self, alert: SecurityAlert) -> SecurityAlert:
        """Persist an alert and its event relationships atomically."""

        if not isinstance(alert, SecurityAlert):
            raise TypeError("Alert must be a validated SecurityAlert instance")

        if alert.status != "open":
            raise ValueError("New alerts must have open status")

        alert_data = alert.model_dump(mode="json")
        alert_data["event_ids"] = sorted(alert_data["event_ids"])

        alert_json = json.dumps(
            alert_data,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )

        with closing(self._connect()) as connection:
            with connection:
                connection.execute("BEGIN IMMEDIATE")

                existing = connection.execute(
                    """
                    SELECT *
                    FROM security_alerts
                    WHERE tenant_id = ? AND alert_id = ?
                    """,
                    (alert.tenant_id, alert.alert_id),
                ).fetchone()

                if existing is not None:
                    existing_event_ids = [
                        row["event_id"]
                        for row in connection.execute(
                            """
                            SELECT event_id
                            FROM alert_events
                            WHERE tenant_id = ? AND alert_id = ?
                            ORDER BY event_id
                            """,
                            (alert.tenant_id, alert.alert_id),
                        ).fetchall()
                    ]

                    existing_data = {
                        "alert_id": existing["alert_id"],
                        "schema_version": existing["schema_version"],
                        "tenant_id": existing["tenant_id"],
                        "rule_id": existing["rule_id"],
                        "title": existing["title"],
                        "description": existing["description"],
                        "severity": existing["severity"],
                        "confidence": existing["confidence"],
                        "status": existing["status"],
                        "event_ids": existing_event_ids,
                        "evidence_refs": json.loads(existing["evidence_refs_json"]),
                        "created_at": datetime.fromisoformat(existing["created_at"]),
                        "updated_at": datetime.fromisoformat(existing["updated_at"]),
                    }

                    existing_alert = SecurityAlert.model_validate(existing_data)
                    existing_data_json = existing_alert.model_dump(mode="json")
                    existing_data_json["event_ids"] = sorted(
                        existing_data_json["event_ids"]
                    )

                    existing_json = json.dumps(
                        existing_data_json,
                        sort_keys=True,
                        separators=(",", ":"),
                        allow_nan=False,
                    )

                    if existing_json != alert_json:
                        raise ValueError(
                            "Alert ID already exists with different alert data"
                        )

                    return alert.model_copy(deep=True)

                connection.execute(
                    """
                    INSERT INTO security_alerts (
                        tenant_id,
                        alert_id,
                        schema_version,
                        rule_id,
                        title,
                        description,
                        severity,
                        confidence,
                        status,
                        evidence_refs_json,
                        created_at,
                        updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert.tenant_id,
                        alert.alert_id,
                        alert.schema_version,
                        alert.rule_id,
                        alert.title,
                        alert.description,
                        alert.severity,
                        alert.confidence,
                        alert.status,
                        json.dumps(alert.evidence_refs),
                        alert.created_at.isoformat(),
                        alert.updated_at.isoformat(),
                    ),
                )

                connection.executemany(
                    """
                    INSERT INTO alert_events (
                        tenant_id,
                        alert_id,
                        event_id
                    )
                    VALUES (?, ?, ?)
                    """,
                    [
                        (alert.tenant_id, alert.alert_id, event_id)
                        for event_id in alert.event_ids
                    ],
                )

        return alert.model_copy(deep=True)

    def update_alert_status(
        self,
        tenant_id: str,
        alert_id: str,
        new_status: str,
        actor_id: str,
        note: str,
        updated_at: datetime | None = None,
    ) -> SecurityAlert | None:
        """Update an alert status and append an investigation audit record."""

        allowed_statuses = {
            "open",
            "investigating",
            "resolved",
            "dismissed",
        }

        transitions = {
            "open": {"investigating", "resolved", "dismissed"},
            "investigating": {"open", "resolved", "dismissed"},
            "resolved": {"open"},
            "dismissed": {"open"},
        }

        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("Tenant ID cannot be empty")

        if not isinstance(alert_id, str) or not alert_id.strip():
            raise ValueError("Alert ID cannot be empty")

        if not isinstance(new_status, str) or new_status not in allowed_statuses:
            raise ValueError("Invalid alert status")

        if not isinstance(actor_id, str) or not actor_id.strip():
            raise ValueError("Actor ID cannot be empty")

        if actor_id != actor_id.strip() or len(actor_id) > 128:
            raise ValueError("Invalid actor ID")

        if not isinstance(note, str) or not note.strip():
            raise ValueError("Investigation note cannot be empty")

        if note != note.strip() or len(note) > 1000:
            raise ValueError("Invalid investigation note")

        if updated_at is None:
            updated_at = datetime.now(UTC)

        if (
            not isinstance(updated_at, datetime)
            or updated_at.tzinfo is None
            or updated_at.utcoffset().total_seconds() != 0
        ):
            raise ValueError("Updated timestamp must be UTC")

        with closing(self._connect()) as connection:
            with connection:
                connection.execute("BEGIN IMMEDIATE")

                row = connection.execute(
                    """
                    SELECT status, created_at, updated_at
                    FROM security_alerts
                    WHERE tenant_id = ? AND alert_id = ?
                    """,
                    (tenant_id, alert_id),
                ).fetchone()

                if row is None:
                    return None

                previous_status = row["status"]
                created_at = datetime.fromisoformat(row["created_at"])
                previous_updated_at = datetime.fromisoformat(row["updated_at"])

                if new_status not in transitions[previous_status]:
                    raise ValueError(
                        f"Invalid status transition: {previous_status} -> {new_status}"
                    )

                if updated_at < created_at or updated_at < previous_updated_at:
                    raise ValueError(
                        "Updated timestamp cannot precede alert timestamps"
                    )

                connection.execute(
                    """
                    UPDATE security_alerts
                    SET status = ?, updated_at = ?
                    WHERE tenant_id = ? AND alert_id = ?
                    """,
                    (
                        new_status,
                        updated_at.isoformat(),
                        tenant_id,
                        alert_id,
                    ),
                )

                connection.execute(
                    """
                    INSERT INTO alert_audit_log (
                        tenant_id,
                        audit_id,
                        alert_id,
                        actor_id,
                        action,
                        previous_status,
                        new_status,
                        note,
                        created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tenant_id,
                        uuid4().hex,
                        alert_id,
                        actor_id,
                        "status_changed",
                        previous_status,
                        new_status,
                        note,
                        updated_at.isoformat(),
                    ),
                )

        return self.get_alert(tenant_id, alert_id)

    def get_alert(
        self,
        tenant_id: str,
        alert_id: str,
    ) -> SecurityAlert | None:
        """Retrieve an alert and its relationships within one tenant."""

        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT *
                FROM security_alerts
                WHERE tenant_id = ? AND alert_id = ?
                """,
                (tenant_id, alert_id),
            ).fetchone()

            if row is None:
                return None

            event_rows = connection.execute(
                """
                SELECT event_id
                FROM alert_events
                WHERE tenant_id = ? AND alert_id = ?
                ORDER BY event_id
                """,
                (tenant_id, alert_id),
            ).fetchall()

        alert_data = {
            "alert_id": row["alert_id"],
            "schema_version": row["schema_version"],
            "tenant_id": row["tenant_id"],
            "rule_id": row["rule_id"],
            "title": row["title"],
            "description": row["description"],
            "severity": row["severity"],
            "confidence": row["confidence"],
            "status": row["status"],
            "event_ids": [event_row["event_id"] for event_row in event_rows],
            "evidence_refs": json.loads(row["evidence_refs_json"]),
            "created_at": datetime.fromisoformat(row["created_at"]),
            "updated_at": datetime.fromisoformat(row["updated_at"]),
        }

        alert = SecurityAlert.model_validate(alert_data)
        return alert.model_copy(deep=True)

    def list_alerts(
        self,
        tenant_id: str,
        limit: int = 100,
        offset: int = 0,
        severity: str | None = None,
        status: str | None = None,
    ) -> tuple[list[SecurityAlert], int]:
        """Return paginated alerts scoped to one tenant."""

        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("Tenant ID must be a non-empty string")

        if limit < 1 or limit > 100:
            raise ValueError("Limit must be between 1 and 100")

        if offset < 0:
            raise ValueError("Offset cannot be negative")

        allowed_severities = {"informational", "low", "medium", "high", "critical"}
        allowed_statuses = {"open", "investigating", "resolved", "dismissed"}

        if severity is not None and severity not in allowed_severities:
            raise ValueError("Invalid alert severity")

        if status is not None and status not in allowed_statuses:
            raise ValueError("Invalid alert status")

        conditions = ["tenant_id = ?"]
        parameters: list[str | int] = [tenant_id]

        if severity is not None:
            conditions.append("severity = ?")
            parameters.append(severity)

        if status is not None:
            conditions.append("status = ?")
            parameters.append(status)

        where_clause = " AND ".join(conditions)

        with closing(self._connect()) as connection:
            total = connection.execute(
                f"""
                SELECT COUNT(*)
                FROM security_alerts
                WHERE {where_clause}
                """,
                parameters,
            ).fetchone()[0]

            rows = connection.execute(
                f"""
                SELECT alert_id
                FROM security_alerts
                WHERE {where_clause}
                ORDER BY created_at DESC, alert_id ASC
                LIMIT ? OFFSET ?
                """,
                [*parameters, limit, offset],
            ).fetchall()

        alerts = []

        for row in rows:
            alert = self.get_alert(tenant_id, row["alert_id"])
            if alert is not None:
                alerts.append(alert)

        return alerts, total

    def create_investigation_note(
        self,
        tenant_id: str,
        alert_id: str,
        actor_id: str,
        note: str,
    ) -> dict | None:
        """Create an append-only investigation note for a tenant alert."""

        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("Tenant ID cannot be empty")

        if tenant_id != tenant_id.strip():
            raise ValueError("Invalid tenant ID")

        if not isinstance(alert_id, str) or not alert_id.strip():
            raise ValueError("Alert ID cannot be empty")

        if alert_id != alert_id.strip():
            raise ValueError("Invalid alert ID")

        if not isinstance(actor_id, str) or not actor_id.strip():
            raise ValueError("Actor ID cannot be empty")

        if actor_id != actor_id.strip() or len(actor_id) > 128:
            raise ValueError("Invalid actor ID")

        if not isinstance(note, str) or not note.strip():
            raise ValueError("Investigation note cannot be empty")

        if note != note.strip() or len(note) > 1000:
            raise ValueError("Invalid investigation note")

        note_id = uuid4().hex
        created_at = datetime.now(UTC)

        with closing(self._connect()) as connection:
            with connection:
                connection.execute("BEGIN IMMEDIATE")

                alert = connection.execute(
                    """
                    SELECT alert_id
                    FROM security_alerts
                    WHERE tenant_id = ? AND alert_id = ?
                    """,
                    (tenant_id, alert_id),
                ).fetchone()

                if alert is None:
                    return None

                connection.execute(
                    """
                    INSERT INTO alert_investigation_notes (
                        tenant_id,
                        note_id,
                        alert_id,
                        actor_id,
                        note,
                        created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tenant_id,
                        note_id,
                        alert_id,
                        actor_id,
                        note,
                        created_at.isoformat(),
                    ),
                )

        return {
            "note_id": note_id,
            "tenant_id": tenant_id,
            "alert_id": alert_id,
            "actor_id": actor_id,
            "note": note,
            "created_at": created_at,
        }

    def list_investigation_notes(
        self,
        tenant_id: str,
        alert_id: str,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict], int]:
        """Retrieve investigation notes scoped to one tenant and alert."""

        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("Tenant ID cannot be empty")

        if tenant_id != tenant_id.strip():
            raise ValueError("Invalid tenant ID")

        if not isinstance(alert_id, str) or not alert_id.strip():
            raise ValueError("Alert ID cannot be empty")

        if alert_id != alert_id.strip():
            raise ValueError("Invalid alert ID")

        if not isinstance(limit, int) or isinstance(limit, bool):
            raise ValueError("Limit must be an integer")

        if limit < 1 or limit > 100:
            raise ValueError("Limit must be between 1 and 100")

        if not isinstance(offset, int) or isinstance(offset, bool):
            raise ValueError("Offset must be an integer")

        if offset < 0:
            raise ValueError("Offset cannot be negative")

        with closing(self._connect()) as connection:
            total = connection.execute(
                """
                SELECT COUNT(*)
                FROM alert_investigation_notes
                WHERE tenant_id = ? AND alert_id = ?
                """,
                (tenant_id, alert_id),
            ).fetchone()[0]

            rows = connection.execute(
                """
                SELECT note_id, tenant_id, alert_id, actor_id, note, created_at
                FROM alert_investigation_notes
                WHERE tenant_id = ? AND alert_id = ?
                ORDER BY created_at ASC, note_id ASC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, alert_id, limit, offset),
            ).fetchall()

        notes = [
            {
                "note_id": row["note_id"],
                "tenant_id": row["tenant_id"],
                "alert_id": row["alert_id"],
                "actor_id": row["actor_id"],
                "note": row["note"],
                "created_at": datetime.fromisoformat(row["created_at"]),
            }
            for row in rows
        ]

        return notes, total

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
