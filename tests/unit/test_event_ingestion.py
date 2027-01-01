from datetime import UTC, datetime

import pytest

from bankshield.event_ingestion import (
    EventConflictError,
    EventStoreCapacityError,
    IngestionContext,
    InMemoryEventStore,
    SourceIdentityMismatchError,
)
from bankshield.event_schemas import SecurityEvent


def make_event(event_id: str = "evt-test-0001") -> SecurityEvent:
    return SecurityEvent(
        event_id=event_id,
        schema_version="1.0",
        event_type="FIREWALL_BREACH_SUSPECTED",
        source_id="synthetic-firewall-01",
        observed_at=datetime(2027, 1, 1, 12, 0, tzinfo=UTC),
        received_at=datetime(2027, 1, 1, 12, 0, 2, tzinfo=UTC),
        severity="high",
        description="Synthetic firewall security event",
        source_asset="synthetic-host-01",
        target_asset="synthetic-gateway-01",
        correlation_id="corr-test-0001",
        evidence_refs=["evidence-test-01"],
        attributes={"environment": "isolated-lab"},
    )


def make_context(
    tenant_id: str = "bank-test-01",
    source_id: str = "synthetic-firewall-01",
) -> IngestionContext:
    return IngestionContext(
        tenant_id=tenant_id,
        source_id=source_id,
    )


def test_valid_event_is_accepted():
    store = InMemoryEventStore()

    result = store.ingest(make_event(), make_context())

    assert result.status == "accepted"
    assert result.event.event_id == "evt-test-0001"
    assert store.count("bank-test-01") == 1


def test_identical_event_is_reported_as_duplicate():
    store = InMemoryEventStore()
    event = make_event()
    context = make_context()

    store.ingest(event, context)
    result = store.ingest(event, context)

    assert result.status == "duplicate"
    assert store.count("bank-test-01") == 1


def test_event_source_mismatch_is_rejected():
    store = InMemoryEventStore()
    context = make_context(source_id="different-source")

    with pytest.raises(SourceIdentityMismatchError):
        store.ingest(make_event(), context)

    assert store.count("bank-test-01") == 0


def test_reused_event_id_with_different_data_is_rejected():
    store = InMemoryEventStore()
    context = make_context()

    store.ingest(make_event(), context)

    changed_event = make_event().model_copy(
        update={"description": "Changed synthetic event"}
    )

    with pytest.raises(EventConflictError):
        store.ingest(changed_event, context)

    assert store.count("bank-test-01") == 1


def test_same_event_id_is_isolated_between_tenants():
    store = InMemoryEventStore()
    event = make_event()

    first = store.ingest(event, make_context("bank-test-01"))
    second = store.ingest(event, make_context("bank-test-02"))

    assert first.status == "accepted"
    assert second.status == "accepted"
    assert store.count("bank-test-01") == 1
    assert store.count("bank-test-02") == 1


def test_store_capacity_is_enforced():
    store = InMemoryEventStore(max_events=1)

    store.ingest(make_event(), make_context())

    with pytest.raises(EventStoreCapacityError):
        store.ingest(
            make_event("evt-test-0002"),
            make_context(),
        )

    assert store.count("bank-test-01") == 1


def test_empty_tenant_identity_is_rejected():
    with pytest.raises(ValueError):
        IngestionContext(
            tenant_id=" ",
            source_id="synthetic-firewall-01",
        )


def test_tenant_identity_with_surrounding_whitespace_is_rejected():
    with pytest.raises(ValueError):
        IngestionContext(
            tenant_id=" bank-test-01 ",
            source_id="synthetic-firewall-01",
        )


def test_source_identity_with_surrounding_whitespace_is_rejected():
    with pytest.raises(ValueError):
        IngestionContext(
            tenant_id="bank-test-01",
            source_id=" synthetic-firewall-01 ",
        )


def test_tenant_identity_over_128_characters_is_rejected():
    with pytest.raises(ValueError):
        IngestionContext(
            tenant_id="t" * 129,
            source_id="synthetic-firewall-01",
        )


def test_source_identity_over_128_characters_is_rejected():
    with pytest.raises(ValueError):
        IngestionContext(
            tenant_id="bank-test-01",
            source_id="s" * 129,
        )


def test_modifying_original_event_does_not_change_stored_event():
    store = InMemoryEventStore()
    event = make_event()

    store.ingest(event, make_context())

    event.description = "Modified outside the store"

    result = store.ingest(make_event(), make_context())

    assert result.status == "duplicate"
    assert result.event.description == "Synthetic firewall security event"


def test_modifying_returned_event_does_not_change_stored_event():
    store = InMemoryEventStore()

    result = store.ingest(make_event(), make_context())
    result.event.description = "Modified by caller"

    duplicate_result = store.ingest(make_event(), make_context())

    assert duplicate_result.status == "duplicate"
    assert duplicate_result.event.description == "Synthetic firewall security event"


def test_list_events_returns_events_for_authenticated_tenant_and_source():
    store = InMemoryEventStore()
    event = make_event()

    store.ingest(event, make_context())

    events, total = store.list_events(
        tenant_id="bank-test-01",
        source_id="synthetic-firewall-01",
    )

    assert total == 1
    assert len(events) == 1
    assert events[0].event_id == "evt-test-0001"
    assert events[0].description == "Synthetic firewall security event"


def test_list_events_does_not_return_events_from_another_tenant():
    store = InMemoryEventStore()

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


def test_list_events_does_not_return_events_from_another_source():
    store = InMemoryEventStore()

    store.ingest(
        make_event(),
        make_context(
            tenant_id="bank-test-01",
            source_id="synthetic-firewall-01",
        ),
    )

    events, total = store.list_events(
        tenant_id="bank-test-01",
        source_id="synthetic-firewall-02",
    )

    assert total == 0
    assert events == []


def test_list_events_filters_by_severity():
    store = InMemoryEventStore()

    high_event = make_event("evt-high")
    low_event = high_event.model_copy(
        update={
            "event_id": "evt-low",
            "severity": "low",
        }
    )

    context = make_context()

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


def test_list_events_filters_by_observed_date_range():
    store = InMemoryEventStore()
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


def test_list_events_supports_pagination():
    store = InMemoryEventStore()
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


def test_list_events_returns_newest_events_first():
    store = InMemoryEventStore()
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


def test_modifying_listed_event_does_not_change_stored_event():
    store = InMemoryEventStore()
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
