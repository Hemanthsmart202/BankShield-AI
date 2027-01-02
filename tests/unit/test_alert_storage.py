import sqlite3

from bankshield.storage import SCHEMA_VERSION, SQLiteEventStore


def test_fresh_database_uses_schema_version_two(tmp_path):
    database_path = tmp_path / "fresh.db"

    SQLiteEventStore(str(database_path))

    with sqlite3.connect(database_path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]

    assert SCHEMA_VERSION == 2
    assert version == 2


def test_schema_v2_creates_required_tables(tmp_path):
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
    }.issubset(tables)


def test_version_one_database_migrates_to_version_two(tmp_path):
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

    assert version == 2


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


def test_reopening_version_two_database_preserves_schema(tmp_path):
    database_path = tmp_path / "reopen_v2.db"

    SQLiteEventStore(str(database_path))
    SQLiteEventStore(str(database_path))

    with sqlite3.connect(database_path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]

    assert version == 2
