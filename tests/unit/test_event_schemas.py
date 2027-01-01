from datetime import UTC, datetime, timezone

import pytest
from pydantic import ValidationError

from bankshield.event_schemas import SecurityEvent


def valid_security_event():
    return SecurityEvent(
        event_id="evt-test-0001",
        schema_version="1.0",
        event_type="FIREWALL_BREACH_SUSPECTED",
        source_id="synthetic-firewall-01",
        observed_at=datetime(2027, 1, 1, 12, 0, 0, tzinfo=UTC),
        received_at=datetime(2027, 1, 1, 12, 0, 2, tzinfo=UTC),
        severity="high",
        description="Unexpected firewall security event detected",
        source_asset="synthetic-host-01",
        target_asset="synthetic-bank-gateway-01",
        correlation_id="corr-test-0001",
        evidence_refs=[],
        attributes={
            "environment": "isolated-lab",
            "test_case": "firewall-bypass-simulation",
        },
    )


def test_valid_security_event():
    event = valid_security_event()

    assert event.event_id == "evt-test-0001"
    assert event.event_type == "FIREWALL_BREACH_SUSPECTED"
    assert event.severity == "high"
    assert event.attributes["environment"] == "isolated-lab"


def test_invalid_severity_rejected():
    data = valid_security_event().model_dump()
    data["severity"] = "extreme"

    with pytest.raises(ValidationError):
        SecurityEvent.model_validate(data)


def test_invalid_event_type_rejected():
    data = valid_security_event().model_dump()
    data["event_type"] = "UNAUTHORISED_EVENT"

    with pytest.raises(ValidationError):
        SecurityEvent.model_validate(data)


def test_naive_timestamp_rejected():
    data = valid_security_event().model_dump()
    data["observed_at"] = datetime(2027, 1, 1, 12, 0, 0)

    with pytest.raises(ValidationError):
        SecurityEvent.model_validate(data)


def test_non_utc_timestamp_rejected():
    from datetime import timedelta

    data = valid_security_event().model_dump()
    data["observed_at"] = datetime(
        2027,
        1,
        1,
        12,
        0,
        0,
        tzinfo=timezone(timedelta(hours=4)),
    )

    with pytest.raises(ValidationError):
        SecurityEvent.model_validate(data)


def test_unexpected_fields_rejected():
    data = valid_security_event().model_dump()
    data["unknown_field"] = "unexpected"

    with pytest.raises(ValidationError):
        SecurityEvent.model_validate(data)


def test_more_than_20_evidence_refs_rejected():
    data = valid_security_event().model_dump()
    data["evidence_refs"] = [f"evidence-{i}" for i in range(21)]

    with pytest.raises(ValidationError):
        SecurityEvent.model_validate(data)


def test_more_than_50_attributes_rejected():
    data = valid_security_event().model_dump()
    data["attributes"] = {f"attribute-{i}": f"value-{i}" for i in range(51)}

    with pytest.raises(ValidationError):
        SecurityEvent.model_validate(data)


def test_attribute_key_over_64_characters_rejected():
    data = valid_security_event().model_dump()
    data["attributes"] = {"k" * 65: "value"}

    with pytest.raises(ValidationError):
        SecurityEvent.model_validate(data)


def test_attribute_string_over_500_characters_rejected():
    data = valid_security_event().model_dump()
    data["attributes"] = {"description": "x" * 501}

    with pytest.raises(ValidationError):
        SecurityEvent.model_validate(data)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_attribute_float_rejected(value):
    data = valid_security_event().model_dump()
    data["attributes"] = {"measurement": value}

    with pytest.raises(ValidationError):
        SecurityEvent.model_validate(data)
