import sqlite3
from datetime import UTC, datetime

import pytest

from bankshield.alert_schemas import SecurityAlert
from bankshield.event_ingestion import IngestionContext
from bankshield.storage import SCHEMA_VERSION, SQLiteEventStore

from .test_event_ingestion import make_event


def test_create_alert_persists_alert_and_event_relationship(tmp_path):
    database_path = tmp_path / "alerts.db"
    store = SQLiteEventStore(str(database_path))

    event = make_event()
    context = IngestionContext(
        tenant_id="bank-test-01",
        source_id="synthetic-firewall-01",
    )
    store.ingest(event, context)

    alert = make_alert()

    result = store.create_alert(alert)

    assert result.alert_id == "alert-test-0001"
    assert result.event_ids == ["evt-test-0001"]


def make_alert(
    alert_id: str = "alert-test-0001",
    tenant_id: str = "bank-test-01",
) -> SecurityAlert:
    now = datetime(2027, 1, 2, 8, 0, tzinfo=UTC)

    return SecurityAlert(
        alert_id=alert_id,
        schema_version="1.0",
        tenant_id=tenant_id,
        rule_id="RULE-FIREWALL-001",
        title="Suspicious firewall activity",
        description="A synthetic firewall security event requires investigation",
        severity="high",
        confidence=0.95,
        status="open",
        event_ids=["evt-test-0001"],
        evidence_refs=["evidence-test-0001"],
        created_at=now,
        updated_at=now,
    )


def test_fresh_database_uses_schema_version_four(tmp_path):
    database_path = tmp_path / "fresh.db"

    SQLiteEventStore(str(database_path))

    with sqlite3.connect(database_path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]

    assert SCHEMA_VERSION == 4
    assert version == 4


def test_schema_v4_creates_required_tables(tmp_path):
    database_path = tmp_path / "schema.db"

    SQLiteEventStore(str(database_path))

    with sqlite3.connect(database_path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
                """
            )
        }

    assert {
        "security_events",
        "security_alerts",
        "alert_events",
        "alert_audit_log",
        "detection_outbox",
        "alert_investigation_notes",
    }.issubset(tables)


def test_version_one_database_migrates_to_version_four(tmp_path):
    database_path = tmp_path / "version_one.db"

    with sqlite3.connect(database_path) as connection:
        connection.execute(
            """
            CREATE TABLE security_events (
                tenant_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                event_json TEXT NOT NULL,
                PRIMARY KEY (tenant_id, event_id)
            )
            """
        )
        connection.execute("PRAGMA user_version = 1")

    SQLiteEventStore(str(database_path))

    with sqlite3.connect(database_path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]

    assert version == 4


def test_version_one_migration_preserves_existing_events(tmp_path):
    database_path = tmp_path / "existing_events.db"
    original_event_json = '{"description":"Existing test event"}'

    with sqlite3.connect(database_path) as connection:
        connection.execute(
            """
            CREATE TABLE security_events (
                tenant_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                event_json TEXT NOT NULL,
                PRIMARY KEY (tenant_id, event_id)
            )
            """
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
                "bank-test-01",
                "evt-existing-001",
                "source-test-01",
                original_event_json,
            ),
        )
        connection.execute("PRAGMA user_version = 1")

    SQLiteEventStore(str(database_path))

    with sqlite3.connect(database_path) as connection:
        stored_event = connection.execute(
            """
            SELECT event_json
            FROM security_events
            WHERE tenant_id = ? AND event_id = ?
            """,
            ("bank-test-01", "evt-existing-001"),
        ).fetchone()

    assert stored_event is not None
    assert stored_event[0] == original_event_json


def test_reopening_version_four_database_preserves_schema(tmp_path):
    database_path = tmp_path / "reopen_v2.db"

    SQLiteEventStore(str(database_path))
    SQLiteEventStore(str(database_path))

    with sqlite3.connect(database_path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]

    assert version == 4


def test_creating_identical_alert_twice_is_idempotent(tmp_path):
    database_path = tmp_path / "duplicate_alert.db"
    store = SQLiteEventStore(str(database_path))

    store.ingest(
        make_event(),
        IngestionContext(
            tenant_id="bank-test-01",
            source_id="synthetic-firewall-01",
        ),
    )

    alert = make_alert()

    first = store.create_alert(alert)
    second = store.create_alert(alert)

    assert first == second


def test_creating_alert_with_same_id_but_different_data_fails(tmp_path):
    database_path = tmp_path / "conflicting_alert.db"
    store = SQLiteEventStore(str(database_path))

    store.ingest(
        make_event(),
        IngestionContext(
            tenant_id="bank-test-01",
            source_id="synthetic-firewall-01",
        ),
    )

    original_alert = make_alert()
    store.create_alert(original_alert)

    conflicting_alert = original_alert.model_copy(
        update={"title": "Different alert title"}
    )

    with pytest.raises(ValueError):
        store.create_alert(conflicting_alert)


def test_identical_alert_with_different_event_order_is_idempotent(tmp_path):
    database_path = tmp_path / "event_order_alert.db"
    store = SQLiteEventStore(str(database_path))

    context = IngestionContext(
        tenant_id="bank-test-01",
        source_id="synthetic-firewall-01",
    )

    store.ingest(make_event("evt-test-0001"), context)
    store.ingest(make_event("evt-test-0002"), context)

    original_alert = make_alert().model_copy(
        update={"event_ids": ["evt-test-0001", "evt-test-0002"]}
    )

    store.create_alert(original_alert)

    reordered_alert = original_alert.model_copy(
        update={"event_ids": ["evt-test-0002", "evt-test-0001"]}
    )

    result = store.create_alert(reordered_alert)

    assert result.alert_id == original_alert.alert_id
    assert result.event_ids == reordered_alert.event_ids


def test_get_alert_retrieves_persisted_alert_and_relationships(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "get_alert.db"))

    store.ingest(
        make_event(),
        IngestionContext(
            tenant_id="bank-test-01",
            source_id="synthetic-firewall-01",
        ),
    )

    store.create_alert(make_alert())

    result = store.get_alert("bank-test-01", "alert-test-0001")

    assert result is not None
    assert result.alert_id == "alert-test-0001"
    assert result.tenant_id == "bank-test-01"
    assert result.title == "Suspicious firewall activity"
    assert result.severity == "high"
    assert result.event_ids == ["evt-test-0001"]
    assert result.evidence_refs == ["evidence-test-0001"]


def test_get_alert_returns_none_when_alert_does_not_exist(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "missing_alert.db"))

    result = store.get_alert("bank-test-01", "unknown-alert")

    assert result is None


def test_get_alert_prevents_cross_tenant_retrieval(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "tenant_alert.db"))

    store.ingest(
        make_event(),
        IngestionContext(
            tenant_id="bank-test-01",
            source_id="synthetic-firewall-01",
        ),
    )

    store.create_alert(make_alert())

    result = store.get_alert("bank-test-02", "alert-test-0001")

    assert result is None


def test_get_alert_returns_independent_model_copy(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "alert_copy.db"))

    store.ingest(
        make_event(),
        IngestionContext(
            tenant_id="bank-test-01",
            source_id="synthetic-firewall-01",
        ),
    )

    store.create_alert(make_alert())

    retrieved_alert = store.get_alert(
        "bank-test-01",
        "alert-test-0001",
    )

    assert retrieved_alert is not None

    retrieved_alert.title = "Modified in memory"

    second_retrieval = store.get_alert(
        "bank-test-01",
        "alert-test-0001",
    )

    assert second_retrieval is not None
    assert second_retrieval.title == "Suspicious firewall activity"


def test_audit_log_prevents_update(tmp_path):
    database_path = tmp_path / "audit_update.db"
    store = SQLiteEventStore(str(database_path))

    store.ingest(
        make_event(),
        IngestionContext(
            tenant_id="bank-test-01",
            source_id="synthetic-firewall-01",
        ),
    )
    store.create_alert(make_alert())

    with sqlite3.connect(database_path) as connection:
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
                "bank-test-01",
                "audit-test-0001",
                "alert-test-0001",
                "investigator-001",
                "status_changed",
                "open",
                "investigating",
                "Starting investigation",
                datetime.now(UTC).isoformat(),
            ),
        )

        with pytest.raises(
            sqlite3.IntegrityError,
            match="Audit records cannot be modified",
        ):
            connection.execute(
                """
                UPDATE alert_audit_log
                SET note = ?
                WHERE tenant_id = ? AND audit_id = ?
                """,
                (
                    "Tampered note",
                    "bank-test-01",
                    "audit-test-0001",
                ),
            )


def test_audit_log_prevents_delete(tmp_path):
    database_path = tmp_path / "audit_delete.db"
    store = SQLiteEventStore(str(database_path))

    store.ingest(
        make_event(),
        IngestionContext(
            tenant_id="bank-test-01",
            source_id="synthetic-firewall-01",
        ),
    )
    store.create_alert(make_alert())

    with sqlite3.connect(database_path) as connection:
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
                "bank-test-01",
                "audit-test-0002",
                "alert-test-0001",
                "investigator-001",
                "status_changed",
                "open",
                "investigating",
                "Starting investigation",
                datetime.now(UTC).isoformat(),
            ),
        )

        with pytest.raises(
            sqlite3.IntegrityError,
            match="Audit records cannot be deleted",
        ):
            connection.execute(
                """
                DELETE FROM alert_audit_log
                WHERE tenant_id = ? AND audit_id = ?
                """,
                ("bank-test-01", "audit-test-0002"),
            )


def test_update_alert_status_to_investigating_creates_audit_record(tmp_path):
    database_path = tmp_path / "status_update.db"
    store = SQLiteEventStore(str(database_path))

    event = make_event()
    context = IngestionContext(
        tenant_id="bank-test-01",
        source_id="synthetic-firewall-01",
    )
    store.ingest(event, context)

    store.create_alert(make_alert())

    updated_at = datetime(2027, 1, 2, 9, 0, tzinfo=UTC)

    result = store.update_alert_status(
        tenant_id="bank-test-01",
        alert_id="alert-test-0001",
        new_status="investigating",
        actor_id="analyst-001",
        note="Analyst started investigating the alert",
        updated_at=updated_at,
    )

    assert result is not None
    assert result.status == "investigating"
    assert result.updated_at == updated_at

    with sqlite3.connect(database_path) as connection:
        audit = connection.execute(
            """
            SELECT actor_id, action, previous_status, new_status, note
            FROM alert_audit_log
            WHERE tenant_id = ? AND alert_id = ?
            """,
            ("bank-test-01", "alert-test-0001"),
        ).fetchone()

    assert audit == (
        "analyst-001",
        "status_changed",
        "open",
        "investigating",
        "Analyst started investigating the alert",
    )


def test_update_alert_status_rejects_invalid_transition(tmp_path):
    database_path = tmp_path / "invalid_transition.db"
    store = SQLiteEventStore(str(database_path))

    event = make_event()
    context = IngestionContext(
        tenant_id="bank-test-01",
        source_id="synthetic-firewall-01",
    )
    store.ingest(event, context)
    store.create_alert(make_alert())

    with pytest.raises(ValueError, match="Invalid status transition"):
        store.update_alert_status(
            tenant_id="bank-test-01",
            alert_id="alert-test-0001",
            new_status="open",
            actor_id="analyst-001",
            note="Attempting an invalid transition",
        )

    alert = store.get_alert("bank-test-01", "alert-test-0001")

    assert alert is not None
    assert alert.status == "open"

    with sqlite3.connect(database_path) as connection:
        audit_count = connection.execute(
            """
            SELECT COUNT(*)
            FROM alert_audit_log
            WHERE tenant_id = ? AND alert_id = ?
            """,
            ("bank-test-01", "alert-test-0001"),
        ).fetchone()[0]

    assert audit_count == 0


def test_update_alert_status_prevents_cross_tenant_access(tmp_path):
    database_path = tmp_path / "tenant_isolation.db"
    store = SQLiteEventStore(str(database_path))

    event = make_event()
    context = IngestionContext(
        tenant_id="bank-test-01",
        source_id="synthetic-firewall-01",
    )
    store.ingest(event, context)
    store.create_alert(make_alert())

    result = store.update_alert_status(
        tenant_id="bank-test-02",
        alert_id="alert-test-0001",
        new_status="investigating",
        actor_id="analyst-002",
        note="Cross-tenant access attempt",
    )

    assert result is None

    original_alert = store.get_alert("bank-test-01", "alert-test-0001")
    assert original_alert is not None
    assert original_alert.status == "open"


def test_update_alert_status_rejects_non_string_status(tmp_path):
    database_path = tmp_path / "invalid_status.db"
    store = SQLiteEventStore(str(database_path))

    with pytest.raises(ValueError, match="Invalid alert status"):
        store.update_alert_status(
            tenant_id="bank-test-01",
            alert_id="alert-test-0001",
            new_status=["investigating"],
            actor_id="analyst-001",
            note="Testing invalid status type",
        )


def test_list_alerts_is_tenant_scoped_and_paginated(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "list_alerts.db"))

    context = IngestionContext(
        tenant_id="bank-test-01",
        source_id="synthetic-firewall-01",
    )
    store.ingest(make_event(), context)

    first = make_alert(
        alert_id="alert-test-0001",
    ).model_copy(
        update={
            "created_at": datetime(2027, 1, 2, 8, 0, tzinfo=UTC),
            "updated_at": datetime(2027, 1, 2, 8, 0, tzinfo=UTC),
        }
    )

    second = make_alert(
        alert_id="alert-test-0002",
    ).model_copy(
        update={
            "created_at": datetime(2027, 1, 2, 9, 0, tzinfo=UTC),
            "updated_at": datetime(2027, 1, 2, 9, 0, tzinfo=UTC),
        }
    )

    store.create_alert(first)
    store.create_alert(second)

    alerts, total = store.list_alerts(
        tenant_id="bank-test-01",
        limit=1,
        offset=0,
    )

    assert total == 2
    assert len(alerts) == 1
    assert alerts[0].alert_id == "alert-test-0002"
    assert alerts[0].event_ids == ["evt-test-0001"]

    other_tenant_alerts, other_total = store.list_alerts(
        tenant_id="bank-test-02",
    )

    assert other_tenant_alerts == []
    assert other_total == 0


def test_list_alerts_filters_by_severity_and_status(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "filtered_alerts.db"))

    store.ingest(
        make_event(),
        IngestionContext(
            tenant_id="bank-test-01",
            source_id="synthetic-firewall-01",
        ),
    )

    high_alert = make_alert(
        alert_id="alert-test-high",
    )

    critical_alert = make_alert(
        alert_id="alert-test-critical",
    ).model_copy(update={"severity": "critical"})

    low_alert = make_alert(
        alert_id="alert-test-low",
    ).model_copy(update={"severity": "low"})

    store.create_alert(high_alert)
    store.create_alert(critical_alert)
    store.create_alert(low_alert)

    store.update_alert_status(
        tenant_id="bank-test-01",
        alert_id="alert-test-high",
        new_status="investigating",
        actor_id="analyst-001",
        note="Investigation started",
        updated_at=datetime(2027, 1, 2, 9, 0, tzinfo=UTC),
    )

    alerts, total = store.list_alerts(
        tenant_id="bank-test-01",
        severity="high",
        status="investigating",
    )

    assert total == 1
    assert len(alerts) == 1
    assert alerts[0].alert_id == "alert-test-high"
    assert alerts[0].severity == "high"
    assert alerts[0].status == "investigating"


@pytest.mark.parametrize(
    "tenant_id",
    ["", "   ", None, 123],
)
def test_list_alerts_rejects_invalid_tenant_id(tmp_path, tenant_id):
    store = SQLiteEventStore(str(tmp_path / "invalid_tenant.db"))

    with pytest.raises(ValueError, match="Tenant ID must be a non-empty string"):
        store.list_alerts(tenant_id=tenant_id)


def test_create_investigation_note_persists_note(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "investigation_note.db"))

    store.ingest(
        make_event(),
        IngestionContext(
            tenant_id="bank-test-01",
            source_id="synthetic-firewall-01",
        ),
    )
    store.create_alert(make_alert())

    result = store.create_investigation_note(
        tenant_id="bank-test-01",
        alert_id="alert-test-0001",
        actor_id="analyst-001",
        note="Reviewed firewall event and identified suspicious activity.",
    )

    assert result is not None
    assert result["tenant_id"] == "bank-test-01"
    assert result["alert_id"] == "alert-test-0001"
    assert result["actor_id"] == "analyst-001"
    assert result["note"] == (
        "Reviewed firewall event and identified suspicious activity."
    )
    assert result["note_id"]
    assert result["created_at"].tzinfo == UTC


def test_list_investigation_notes_returns_chronological_paginated_notes(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "note_pagination.db"))

    store.ingest(
        make_event(),
        IngestionContext(
            tenant_id="bank-test-01",
            source_id="synthetic-firewall-01",
        ),
    )
    store.create_alert(make_alert())

    first = store.create_investigation_note(
        "bank-test-01",
        "alert-test-0001",
        "analyst-001",
        "First investigation observation.",
    )
    second = store.create_investigation_note(
        "bank-test-01",
        "alert-test-0001",
        "analyst-002",
        "Second investigation observation.",
    )

    assert first is not None
    assert second is not None

    notes, total = store.list_investigation_notes(
        tenant_id="bank-test-01",
        alert_id="alert-test-0001",
        limit=1,
        offset=0,
    )

    assert total == 2
    assert len(notes) == 1
    assert notes[0]["note_id"] == first["note_id"]

    second_page, second_total = store.list_investigation_notes(
        tenant_id="bank-test-01",
        alert_id="alert-test-0001",
        limit=1,
        offset=1,
    )

    assert second_total == 2
    assert len(second_page) == 1
    assert second_page[0]["note_id"] == second["note_id"]


def test_investigation_notes_prevent_cross_tenant_access(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "note_tenant_isolation.db"))

    store.ingest(
        make_event(),
        IngestionContext(
            tenant_id="bank-test-01",
            source_id="synthetic-firewall-01",
        ),
    )
    store.create_alert(make_alert())

    created = store.create_investigation_note(
        tenant_id="bank-test-01",
        alert_id="alert-test-0001",
        actor_id="analyst-001",
        note="Confidential investigation observation.",
    )

    assert created is not None

    cross_tenant_result = store.create_investigation_note(
        tenant_id="bank-test-02",
        alert_id="alert-test-0001",
        actor_id="analyst-002",
        note="Unauthorised cross-tenant attempt.",
    )

    assert cross_tenant_result is None

    notes, total = store.list_investigation_notes(
        tenant_id="bank-test-02",
        alert_id="alert-test-0001",
    )

    assert notes == []
    assert total == 0

    original_notes, original_total = store.list_investigation_notes(
        tenant_id="bank-test-01",
        alert_id="alert-test-0001",
    )

    assert original_total == 1
    assert len(original_notes) == 1
    assert original_notes[0]["note_id"] == created["note_id"]


def test_investigation_notes_prevent_update(tmp_path):
    database_path = tmp_path / "investigation_note_update.db"
    store = SQLiteEventStore(str(database_path))

    store.ingest(
        make_event(),
        IngestionContext(
            tenant_id="bank-test-01",
            source_id="synthetic-firewall-01",
        ),
    )
    store.create_alert(make_alert())

    created = store.create_investigation_note(
        tenant_id="bank-test-01",
        alert_id="alert-test-0001",
        actor_id="investigator-001",
        note="Original investigation finding.",
    )

    assert created is not None

    with sqlite3.connect(database_path) as connection:
        with pytest.raises(
            sqlite3.IntegrityError,
            match="Investigation notes cannot be modified",
        ):
            connection.execute(
                """
                UPDATE alert_investigation_notes
                SET note = ?
                WHERE tenant_id = ? AND note_id = ?
                """,
                (
                    "Tampered investigation finding.",
                    "bank-test-01",
                    created["note_id"],
                ),
            )


def test_investigation_notes_prevent_delete(tmp_path):
    database_path = tmp_path / "investigation_note_delete.db"
    store = SQLiteEventStore(str(database_path))

    store.ingest(
        make_event(),
        IngestionContext(
            tenant_id="bank-test-01",
            source_id="synthetic-firewall-01",
        ),
    )
    store.create_alert(make_alert())

    created = store.create_investigation_note(
        tenant_id="bank-test-01",
        alert_id="alert-test-0001",
        actor_id="investigator-001",
        note="Original investigation finding.",
    )

    assert created is not None

    with sqlite3.connect(database_path) as connection:
        with pytest.raises(
            sqlite3.IntegrityError,
            match="Investigation notes cannot be deleted",
        ):
            connection.execute(
                """
                DELETE FROM alert_investigation_notes
                WHERE tenant_id = ? AND note_id = ?
                """,
                (
                    "bank-test-01",
                    created["note_id"],
                ),
            )


def test_version_three_database_migrates_to_version_four_and_preserves_alert(
    tmp_path,
):
    database_path = tmp_path / "version_three.db"

    # Create a database with an existing alert.
    store = SQLiteEventStore(str(database_path))
    store.ingest(
        make_event(),
        IngestionContext(
            tenant_id="bank-test-01",
            source_id="synthetic-firewall-01",
        ),
    )
    store.create_alert(make_alert())

    # Simulate the database as it existed at schema version 3.
    with sqlite3.connect(database_path) as connection:
        connection.execute("DROP TRIGGER investigation_notes_prevent_update")
        connection.execute("DROP TRIGGER investigation_notes_prevent_delete")
        connection.execute("DROP TABLE alert_investigation_notes")
        connection.execute("PRAGMA user_version = 3")

    # Reopen the database to trigger the v3-to-v4 migration.
    migrated_store = SQLiteEventStore(str(database_path))

    with sqlite3.connect(database_path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]

        table_exists = connection.execute(
            """
            SELECT 1
            FROM sqlite_master
            WHERE type = 'table'
              AND name = 'alert_investigation_notes'
            """
        ).fetchone()

        trigger_count = connection.execute(
            """
            SELECT COUNT(*)
            FROM sqlite_master
            WHERE type = 'trigger'
              AND name IN (
                  'investigation_notes_prevent_update',
                  'investigation_notes_prevent_delete'
              )
            """
        ).fetchone()[0]

    preserved_alert = migrated_store.get_alert(
        "bank-test-01",
        "alert-test-0001",
    )

    assert version == 4
    assert table_exists is not None
    assert trigger_count == 2
    assert preserved_alert is not None
    assert preserved_alert.alert_id == "alert-test-0001"
