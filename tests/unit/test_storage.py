import os
import sqlite3
import stat

import pytest
from test_event_ingestion import make_context, make_event

from bankshield.event_ingestion import (
    EventConflictError,
    SourceIdentityMismatchError,
)
from bankshield.storage import SCHEMA_VERSION, SQLiteEventStore


def test_valid_event_is_accepted(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "test.db"))

    result = store.ingest(make_event(), make_context())

    assert result.status == "accepted"
    assert result.event.event_id == "evt-test-0001"
    assert store.count("bank-test-01") == 1


def test_identical_event_is_reported_as_duplicate(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "test.db"))
    event = make_event()
    context = make_context()

    store.ingest(event, context)
    result = store.ingest(event, context)

    assert result.status == "duplicate"
    assert store.count("bank-test-01") == 1


def test_event_source_mismatch_is_rejected(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "test.db"))
    context = make_context(source_id="different-source")

    with pytest.raises(SourceIdentityMismatchError):
        store.ingest(make_event(), context)

    assert store.count("bank-test-01") == 0


def test_reused_event_id_with_different_data_is_rejected(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "test.db"))
    context = make_context()

    store.ingest(make_event(), context)

    changed_event = make_event().model_copy(
        update={"description": "Changed synthetic event"}
    )

    with pytest.raises(EventConflictError):
        store.ingest(changed_event, context)

    assert store.count("bank-test-01") == 1


def test_same_event_id_is_isolated_between_tenants(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "test.db"))
    event = make_event()

    first = store.ingest(event, make_context("bank-test-01"))
    second = store.ingest(event, make_context("bank-test-02"))

    assert first.status == "accepted"
    assert second.status == "accepted"
    assert store.count("bank-test-01") == 1
    assert store.count("bank-test-02") == 1


def test_events_persist_after_store_recreation(tmp_path):
    database_path = str(tmp_path / "test.db")

    first_store = SQLiteEventStore(database_path)
    first_store.ingest(make_event(), make_context())

    reopened_store = SQLiteEventStore(database_path)

    assert reopened_store.count("bank-test-01") == 1

    result = reopened_store.ingest(make_event(), make_context())

    assert result.status == "duplicate"


def test_modifying_original_event_does_not_change_stored_event(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "test.db"))
    event = make_event()

    store.ingest(event, make_context())
    event.description = "Modified outside the store"

    result = store.ingest(make_event(), make_context())

    assert result.status == "duplicate"
    assert result.event.description == "Synthetic firewall security event"


def test_modifying_returned_event_does_not_change_stored_event(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "test.db"))

    result = store.ingest(make_event(), make_context())
    result.event.description = "Modified by caller"

    duplicate_result = store.ingest(make_event(), make_context())

    assert duplicate_result.status == "duplicate"
    assert duplicate_result.event.description == "Synthetic firewall security event"


def test_empty_database_path_is_rejected():
    with pytest.raises(ValueError):
        SQLiteEventStore(" ")


def test_in_memory_database_is_rejected():
    with pytest.raises(ValueError):
        SQLiteEventStore(":memory:")


def test_fresh_database_is_created_at_current_schema_version(tmp_path):
    database_path = tmp_path / "fresh.db"

    SQLiteEventStore(str(database_path))

    with sqlite3.connect(database_path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]

    assert version == SCHEMA_VERSION


def test_legacy_database_migrates_without_losing_events(tmp_path):
    database_path = tmp_path / "legacy.db"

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
                tenant_id, event_id, source_id, event_json
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                "bank-test-01",
                "evt-legacy-001",
                "source-test-01",
                '{"description":"Existing legacy event"}',
            ),
        )

    store = SQLiteEventStore(str(database_path))

    assert store.count("bank-test-01") == 1

    with sqlite3.connect(database_path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]

    assert version == SCHEMA_VERSION


def test_reopening_current_database_preserves_schema_and_events(tmp_path):
    database_path = tmp_path / "reopen.db"

    first_store = SQLiteEventStore(str(database_path))
    first_store.ingest(make_event(), make_context())

    reopened_store = SQLiteEventStore(str(database_path))

    assert reopened_store.count("bank-test-01") == 1

    with sqlite3.connect(database_path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]

    assert version == SCHEMA_VERSION


def test_future_schema_version_is_rejected(tmp_path):
    database_path = tmp_path / "future.db"

    with sqlite3.connect(database_path) as connection:
        connection.execute("PRAGMA user_version = 999")

    with pytest.raises(RuntimeError, match="newer than this application supports"):
        SQLiteEventStore(str(database_path))

    with sqlite3.connect(database_path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]

    assert version == 999


def test_database_and_directory_permissions_are_restricted(tmp_path):
    database_path = tmp_path / "private_data" / "bankshield.db"

    SQLiteEventStore(str(database_path))

    directory_permissions = stat.S_IMODE(database_path.parent.stat().st_mode)
    database_permissions = stat.S_IMODE(database_path.stat().st_mode)

    assert directory_permissions & 0o077 == 0
    assert database_permissions == 0o600


def test_insecure_database_directory_is_rejected(tmp_path):
    database_directory = tmp_path / "insecure_data"
    database_directory.mkdir()
    os.chmod(database_directory, 0o755)

    database_path = database_directory / "bankshield.db"

    with pytest.raises(PermissionError, match="permissions must be restricted"):
        SQLiteEventStore(str(database_path))
