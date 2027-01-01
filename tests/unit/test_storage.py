import os
import sqlite3
import stat
from datetime import UTC, datetime

import pytest

from bankshield.event_ingestion import (
    EventConflictError,
    SourceIdentityMismatchError,
)
from bankshield.storage import SCHEMA_VERSION, SQLiteEventStore

from .test_event_ingestion import make_context, make_event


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


def test_list_events_returns_events_for_authenticated_tenant_and_source(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "test.db"))

    store.ingest(make_event(), make_context())

    events, total = store.list_events(
        tenant_id="bank-test-01",
        source_id="synthetic-firewall-01",
    )

    assert total == 1
    assert len(events) == 1
    assert events[0].event_id == "evt-test-0001"
    assert events[0].description == "Synthetic firewall security event"


def test_list_events_does_not_return_events_from_another_tenant(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "test.db"))

    store.ingest(
        make_event(),
        make_context(tenant_id="bank-test-01"),
    )

    events, total = store.list_events(
        tenant_id="bank-test-02",
        source_id="synthetic-firewall-01",
    )

    assert total == 0
    assert events == []


def test_list_events_does_not_return_events_from_another_source(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "test.db"))

    store.ingest(
        make_event(),
        make_context(source_id="synthetic-firewall-01"),
    )

    events, total = store.list_events(
        tenant_id="bank-test-01",
        source_id="synthetic-firewall-02",
    )

    assert total == 0
    assert events == []


def test_list_events_filters_by_severity(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "test.db"))
    context = make_context()

    high_event = make_event("evt-high")
    low_event = high_event.model_copy(
        update={
            "event_id": "evt-low",
            "severity": "low",
        }
    )

    store.ingest(high_event, context)
    store.ingest(low_event, context)

    events, total = store.list_events(
        tenant_id="bank-test-01",
        source_id="synthetic-firewall-01",
        severity="high",
    )

    assert total == 1
    assert len(events) == 1
    assert events[0].event_id == "evt-high"
    assert events[0].severity == "high"


def test_list_events_filters_by_observed_date_range(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "test.db"))
    context = make_context()

    earlier_event = make_event("evt-earlier")
    earlier_event.observed_at = datetime(2026, 12, 31, 10, 0, tzinfo=UTC)

    target_event = make_event("evt-target")
    target_event.observed_at = datetime(2027, 1, 1, 12, 0, tzinfo=UTC)

    later_event = make_event("evt-later")
    later_event.observed_at = datetime(2027, 1, 2, 10, 0, tzinfo=UTC)

    store.ingest(earlier_event, context)
    store.ingest(target_event, context)
    store.ingest(later_event, context)

    events, total = store.list_events(
        tenant_id="bank-test-01",
        source_id="synthetic-firewall-01",
        from_date=datetime(2027, 1, 1, 0, 0, tzinfo=UTC),
        to_date=datetime(2027, 1, 1, 23, 59, tzinfo=UTC),
    )

    assert total == 1
    assert len(events) == 1
    assert events[0].event_id == "evt-target"


def test_list_events_supports_pagination(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "test.db"))
    context = make_context()

    for number in range(1, 4):
        store.ingest(make_event(f"evt-page-{number}"), context)

    events, total = store.list_events(
        tenant_id="bank-test-01",
        source_id="synthetic-firewall-01",
        limit=2,
        offset=1,
    )

    assert total == 3
    assert len(events) == 2
    assert [event.event_id for event in events] == [
        "evt-page-2",
        "evt-page-1",
    ]


def test_list_events_returns_newest_events_first(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "test.db"))
    context = make_context()

    older_event = make_event("evt-older")
    older_event.observed_at = datetime(2026, 12, 31, 10, 0, tzinfo=UTC)

    newer_event = make_event("evt-newer")
    newer_event.observed_at = datetime(2027, 1, 1, 12, 0, tzinfo=UTC)

    store.ingest(older_event, context)
    store.ingest(newer_event, context)

    events, total = store.list_events(
        tenant_id="bank-test-01",
        source_id="synthetic-firewall-01",
    )

    assert total == 2
    assert [event.event_id for event in events] == [
        "evt-newer",
        "evt-older",
    ]


def test_modifying_listed_event_does_not_change_stored_event(tmp_path):
    store = SQLiteEventStore(str(tmp_path / "test.db"))
    store.ingest(make_event(), make_context())

    events, total = store.list_events(
        tenant_id="bank-test-01",
        source_id="synthetic-firewall-01",
    )

    assert total == 1

    events[0].description = "Modified by caller"

    stored_events, stored_total = store.list_events(
        tenant_id="bank-test-01",
        source_id="synthetic-firewall-01",
    )

    assert stored_total == 1
    assert stored_events[0].description == "Synthetic firewall security event"
